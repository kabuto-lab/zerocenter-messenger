#!/usr/bin/env bash
# A separate login for deployment with its own key, then root login over SSH off.
# Without --apply nothing is changed, the script only prints what it would do.
#
#   1. as root:        deploy-user.sh --pubkey FILE.pub --apply
#   2. as deploy:      sudo deploy-user.sh --close-root --apply
#   3. new connection: sudo deploy-user.sh --confirm
#
# Step 2 undoes itself after 10 minutes unless step 3 is run from a NEW
# connection, so a mistake cannot lock the owner out.
# The deploy user has full sudo: it separates keys and logs, not privileges.
set -euo pipefail
umask 022
user=deploy pubkey='' apply=0 action=create
while (($#)); do
    case $1 in
    --pubkey) pubkey=${2:?file}; shift ;;
    --user) user=${2:?name}; shift ;;
    --apply) apply=1 ;;
    --close-root) action=close ;;
    --confirm) action=confirm ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
die() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || die 'run as root or through sudo'
[[ $user =~ ^[a-z][a-z0-9-]{1,30}$ && $user != root && $user != me55* ]] || die 'bad user name'
readonly conf=/etc/ssh/sshd_config.d/00-me55.conf sudoers=/etc/sudoers.d/me55-$user timer=me55-ssh-rollback
keys=/home/$user/.ssh/authorized_keys

case $action in
create)
    [[ -f $pubkey && $(wc -l <"$pubkey") -le 1 ]] || die '--pubkey must name a file with one public key'
    ! grep -q 'PRIVATE KEY' "$pubkey" || die 'this is a PRIVATE key. Give the .pub file and treat this key as exposed'
    print=$(ssh-keygen -lf "$pubkey" | awk '{print $2}') || die 'not a public key'
    if [[ -f /root/.ssh/authorized_keys ]] && ssh-keygen -lf /root/.ssh/authorized_keys | grep -qF "$print"; then
        die 'root already uses this key. Make a separate one for deployment'
    fi
    printf 'user %s with key %s and full sudo\n' "$user" "$print"
    command -v sudo >/dev/null || echo 'sudo is not installed here, it will be'
    [[ $apply == 1 ]] || { echo 'Nothing was changed. Add --apply to do it.'; exit 0; }
    if ! command -v sudo >/dev/null; then # a bare Debian has none
        { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q sudo; } >/dev/null || die 'cannot install sudo'
    fi
    # Steps 2 and 3 are run by the new user, who has no copy of this file yet.
    self=$(readlink -f -- "${BASH_SOURCE[0]}")
    [[ $self == /usr/local/sbin/deploy-user.sh ]] || install -m 0755 -- "$self" /usr/local/sbin/deploy-user.sh
    getent passwd "$user" >/dev/null || useradd --create-home --shell /bin/bash "$user"
    install -d -m 0700 -o "$user" -g "$user" "/home/$user/.ssh"
    install -m 0600 -o "$user" -g "$user" "$pubkey" "$keys"
    tmp=$(mktemp); printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$user" >"$tmp"
    visudo -cqf "$tmp" || die 'sudo rule check failed'
    install -m 0440 "$tmp" "$sudoers"; rm -f "$tmp"
    echo "DONE. Root login still works. Now connect as $user in a NEW window and run step 2." ;;
close)
    [[ ${SUDO_USER:-} == "$user" ]] || die "run this through sudo from a login as $user: that proves the login works"
    [[ -s $keys && -f $sudoers ]] || die 'run step 1 first'
    grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || die 'sshd_config does not read sshd_config.d'
    echo 'SSH: no root login, no passwords; undone after 10 minutes without --confirm'
    [[ $apply == 1 ]] || { echo 'Nothing was changed. Add --apply to do it.'; exit 0; }
    [[ ! -e $conf ]] || die "$conf already exists"
    systemctl stop "$timer.timer" "$timer.service" 2>/dev/null || true
    systemctl reset-failed "$timer.service" 2>/dev/null || true
    systemd-run --quiet --unit="$timer" --on-active=10min /bin/sh -c "rm -f $conf; systemctl reload ssh"
    printf 'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' >"$conf"
    effective=$(sshd -t && sshd -T | grep -cE '^(permitrootlogin|passwordauthentication) no$') || effective=0
    if [[ $effective != 2 ]]; then
        rm -f "$conf"; systemctl stop "$timer.timer"
        die 'another setting overrides this one, nothing was changed'
    fi
    systemctl reload ssh
    # sshd closes its port for a moment while it reads the new settings.
    port=$(sshd -T | awk '$1 == "port" && !n++ {print $2}') up=0
    sleep 2
    for _ in $(seq 1 10); do
        [[ -z $(ss -H -ltn "sport = :$port") ]] || { up=1; break; }
        sleep 1
    done
    if [[ $up == 0 ]]; then
        rm -f "$conf"; systemctl restart ssh; systemctl stop "$timer.timer"
        die 'sshd did not come back, the settings were undone. Keep this window open and check: systemctl status ssh'
    fi
    echo "DONE. Within 10 minutes connect as $user in a NEW window and run step 3." ;;
confirm)
    [[ ${SUDO_USER:-} == "$user" ]] || die "run this through sudo from a login as $user"
    [[ -f $conf ]] || die 'the change was already undone. Repeat step 2'
    systemctl stop "$timer.timer"
    echo 'DONE. Root login over SSH stays off.' ;;
esac
