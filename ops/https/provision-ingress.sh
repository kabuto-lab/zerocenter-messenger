#!/usr/bin/env bash
# Prepare a CLEAN VPS as a new ME55 HTTPS ingress: own user, own new identity,
# relay + mailbox keeper behind nginx with an ordinary site, certificate, firewall.
#
# Without --apply nothing is changed: the script only prints what it would do.
# Running it again is safe: finished steps are reported as "ok" and left alone.
# It never asks for, copies or prints keys, and refuses to run on 45 or 46.
set -euo pipefail
umask 022

usage() {
    cat <<'USAGE'
usage: provision-ingress.sh --host DNS_NAME --binary FILE --binary-sha256 HEX [options]
  --apply              make the changes (default: only show them)
  --path PATH          public WebSocket path          (default /live/updates)
  --ws-port PORT       loopback port of the relay     (default 19443)
  --site DIR           static site to show            (default ./cover-site)
  --acme-email MAIL    contact for Let's Encrypt; needed unless --tls-cert is used
  --tls-cert FILE      existing full chain, with --tls-key FILE
  --no-firewall        leave the firewall alone
DNS_NAME must be in ASCII form (xn--... for Cyrillic names).
USAGE
}

host='' binary='' binary_sha='' path=/live/updates ws_port=19443 email='' cert='' key=''
apply=0 firewall=1
here=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
site=$here/cover-site
while (($#)); do
    case $1 in
    --apply) apply=1 ;;
    --no-firewall) firewall=0 ;;
    --host | --binary | --binary-sha256 | --path | --ws-port | --site | --acme-email | --tls-cert | --tls-key)
        (($# >= 2)) || { usage >&2; exit 2; }
        case $1 in
        --host) host=${2,,} ;;
        --binary) binary=$2 ;;
        --binary-sha256) binary_sha=${2,,} ;;
        --path) path=$2 ;;
        --ws-port) ws_port=$2 ;;
        --site) site=$2 ;;
        --acme-email) email=$2 ;;
        --tls-cert) cert=$2 ;;
        --tls-key) key=$2 ;;
        esac
        shift ;;
    -h | --help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

die() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
ok() { printf '  ok      %s\n' "$*"; }
todo() { printf '  %s  %s\n' "$([[ $apply == 1 ]] && echo 'do    ' || echo 'would ')" "$*"; }
step() { printf '\n[%s]\n' "$*"; }

readonly user=me55-edge service=me55-edge.service state=/var/lib/me55-edge profile=edge
readonly profile_dir=$state/ME55/$profile peer_file=/etc/me55-edge/peer-id
readonly unit=/etc/systemd/system/$service limits=/etc/nginx/conf.d/me55-https-limits.conf
readonly snippet=/etc/nginx/snippets/me55-transport.conf
readonly vhost=/etc/nginx/sites-available/me55-edge.conf vhost_link=/etc/nginx/sites-enabled/me55-edge.conf
readonly hook=/etc/letsencrypt/renewal-hooks/deploy/me55-nginx-reload.sh
readonly known_peers='12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9 12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1'

step 'checks, nothing is changed'
[[ $host =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$ && ${#host} -le 253 ]] || die '--host must be an ASCII DNS name'
[[ ! $host =~ ^[0-9.]+$ ]] || die '--host must be a name, not an IP address'
[[ $path =~ ^(/[A-Za-z0-9_-]+)+$ && ${#path} -le 128 ]] || die '--path may contain only /segments of letters, digits, _ and -'
[[ ${path,,} != *me55* ]] || die 'choose a --path without the product name'
[[ $ws_port =~ ^[0-9]{4,5}$ ]] && ((10#$ws_port >= 1024 && 10#$ws_port <= 65535)) || die '--ws-port must be 1024-65535'
[[ $binary_sha =~ ^[a-f0-9]{64}$ ]] || die '--binary-sha256 must be 64 hex digits'
[[ -f $binary ]] || die "no such file: $binary"
printf '%s  %s\n' "$binary_sha" "$binary" | sha256sum -c --status - || die 'the binary does not match --binary-sha256'
[[ -f $site/index.html && -f $site/404.html ]] || die "$site needs index.html and 404.html"
for file in nginx-http-limits.conf nginx-transport.conf nginx-ingress-site.conf; do
    [[ -f $here/$file ]] || die "missing next to the script: $file"
done
if [[ -n $cert || -n $key ]]; then
    [[ -f $cert && -f $key ]] || die '--tls-cert and --tls-key must both name existing files'
    openssl x509 -in "$cert" -noout -checkhost "$host" | grep 'does match' >/dev/null || die "the certificate is not for $host"
    openssl x509 -in "$cert" -noout -checkend 604800 >/dev/null || die 'the certificate expires within 7 days'
    cert=$(readlink -f -- "$cert") key=$(readlink -f -- "$key")
else
    [[ $email =~ ^[^[:space:]@]+@[^[:space:]@]+$ ]] || die 'give --acme-email, or --tls-cert and --tls-key'
fi
[[ -d /run/systemd/system ]] || die 'systemd is required'
command -v apt-get >/dev/null || die 'Debian or Ubuntu is required'
for old in /var/lib/me55 /var/lib/me55-standby /etc/systemd/system/me55-bootstrap.service /etc/systemd/system/me55-relay@.service; do
    [[ ! -e $old ]] || die "$old exists: this server already runs ME55. Use ROLLOUT_C7.md, part A"
done
if [[ $apply == 1 ]]; then [[ $EUID == 0 ]] || die 'run --apply as root'; fi
if [[ ! -e $vhost && -d /etc/nginx/sites-enabled ]]; then
    other=$(find /etc/nginx/sites-enabled -mindepth 1 ! -name default -printf '%f ' 2>/dev/null)
    [[ -z $other ]] || die "nginx already serves other sites here: $other"
fi
busy=$(ss -H -ltnp "( sport = :80 or sport = :443 )" | grep -v '"nginx"' || true)
[[ -z $busy ]] || die "port 80 or 443 is used by another program: $busy"
if ! systemctl is-active --quiet "$service"; then
    [[ -z $(ss -H -ltn "sport = :$ws_port") ]] || die "port $ws_port is occupied, choose another --ws-port"
fi
nginx_version=''
if command -v nginx >/dev/null; then
    nginx_version=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
else
    nginx_version=$(apt-cache policy nginx 2>/dev/null | sed -n 's/ *Candidate: \([0-9.]*\).*/\1/p')
fi
at_least() { [[ $(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1) == "$2" ]]; }
if [[ -n $nginx_version ]]; then
    at_least "$nginx_version" 1.19.4 || die "nginx $nginx_version is too old, 1.19.4 is needed (Debian 12, Ubuntu 24.04 or newer)"
fi
addresses=$(getent ahosts "$host" | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
if [[ -z $addresses ]]; then
    [[ -n $cert ]] || die "$host does not resolve yet; Let's Encrypt would refuse it"
    printf '  note    %s does not resolve yet\n' "$host"
else
    printf '  note    %s resolves to: %s(compare with the address of this VPS)\n' "$host" "$addresses"
fi
ok "host $host, path $path, backend 127.0.0.1:$ws_port, binary ${binary_sha:0:12}..."

tmp=$(mktemp -d)
backup=/var/backups/me55-edge/$(date -u +%Y%m%dT%H%M%SZ)-$$
nginx_touched=0 changed=0
finish() {
    local code=$?
    trap - EXIT
    if ((code != 0)) && [[ $apply == 1 && $nginx_touched == 1 ]]; then
        printf '\nFAILED. Putting the previous nginx files back.\n' >&2
        local file
        for file in "$limits" "$snippet" "$vhost" "$vhost_link" /etc/nginx/sites-enabled/default; do
            if [[ -e $backup$file || -L $backup$file ]]; then
                cp -a -- "$backup$file" "$file"
            elif [[ -e $backup/new$file ]]; then
                rm -f -- "$file"
            fi
        done
        if nginx -t 2>/dev/null; then systemctl reload nginx || true; fi
        printf 'The identity in %s is kept. Saved files: %s\n' "$state" "$backup" >&2
    fi
    rm -rf -- "$tmp"
    exit "$code"
}
trap finish EXIT

# save PATH: remember the file, or the fact that it did not exist.
save() {
    [[ -e $backup$1 || -L $backup$1 || -e $backup/new$1 ]] && return 0
    if [[ -e $1 || -L $1 ]]; then
        install -d -m 0700 "$backup" && mkdir -p "$backup$(dirname "$1")" && cp -a -- "$1" "$backup$1"
    else
        install -d -m 0700 "$backup" && mkdir -p "$backup/new$(dirname "$1")" && : >"$backup/new$1"
    fi
}
# put NEW DEST MODE: install only when the content differs. Sets changed=1.
put() {
    changed=0
    if [[ -f $2 ]] && cmp -s -- "$1" "$2"; then ok "$2"; return 0; fi
    todo "write $2"
    if [[ $apply == 1 ]]; then
        save "$2"
        install -D -m "$3" -- "$1" "$2"
        changed=1
    fi
}

step 'packages'
missing=()
for package in nginx certbot ufw openssl curl; do
    [[ $package == certbot && -n $cert ]] && continue
    [[ $package == ufw && $firewall == 0 ]] && continue
    dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep 'install ok installed' >/dev/null || missing+=("$package")
done
if ((${#missing[@]})); then
    todo "apt-get install ${missing[*]}"
    if [[ $apply == 1 ]]; then
        apt-get update -q >/dev/null
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${missing[@]}" >/dev/null
    fi
else
    ok 'all installed'
fi
if [[ $apply == 1 ]]; then
    nginx_version=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
    at_least "$nginx_version" 1.19.4 || die "nginx $nginx_version is too old, 1.19.4 is needed"
fi

step 'user and program'
if getent passwd "$user" >/dev/null; then ok "user $user"; else
    todo "create system user $user without a login"
    [[ $apply == 0 ]] || useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
fi
target=/opt/me55/versions/$binary_sha/ME55
if [[ -f $target ]] && printf '%s  %s\n' "$binary_sha" "$target" | sha256sum -c --status -; then ok "$target"; else
    todo "install $target"
    [[ $apply == 0 ]] || install -D -m 0755 -- "$binary" "$target"
fi
restart=0
if [[ $(readlink -f /opt/me55/current 2>/dev/null) == "$(dirname "$target")" ]]; then ok '/opt/me55/current'; else
    previous=''
    [[ ! -e /opt/me55/current ]] || previous=$(readlink -f /opt/me55/current)
    todo "point /opt/me55/current to it${previous:+ (was $previous)}"
    if [[ $apply == 1 ]]; then
        ln -sfn -- "$(dirname "$target")" /opt/me55/.next
        mv -Tf /opt/me55/.next /opt/me55/current
        restart=1
    fi
fi
if [[ $apply == 1 ]]; then
    help=$("$target" --help) || die 'the binary does not start on this system'
    for flag in --https-ingress-listen --https-external --mailbox-keeper; do
        [[ $help == *"$flag"* ]] || die "the binary has no $flag"
    done
fi

step 'identity of the new node'
peer=''
if [[ -f $peer_file && -f $profile_dir/identity.json ]]; then
    peer=$(<"$peer_file")
    ok "existing identity $peer"
else
    todo "create a new identity in $profile_dir (stays on this server, mode 0600)"
    if [[ $apply == 1 ]]; then
        if systemctl is-active --quiet "$service"; then systemctl stop "$service"; fi
        install -d -m 0700 -o "$user" -g "$user" "$state"
        # A short offline start: no listener, no bootstrap, no relay role.
        (cd "$state" && umask 077 && timeout -s INT 60 runuser -u "$user" -- \
            env XDG_DATA_HOME="$state" RUST_LOG=warn "$target" --profile "$profile" --daemon \
            --no-default-bootstrap --no-mdns --transport https-only >"$tmp/first-start" 2>&1) &
        first=$!
        for _ in $(seq 1 50); do
            grep -q '^Peer ID: ' "$tmp/first-start" 2>/dev/null && break
            kill -0 "$first" 2>/dev/null || break
            sleep 1
        done
        sleep 1
        pkill -INT -u "$user" -x ME55 || true
        wait "$first" || true
        peer=$(sed -n 's/^Peer ID: //p' "$tmp/first-start" | head -n1)
        [[ $peer =~ ^12D3KooW[1-9A-HJ-NP-Za-km-z]{44}$ ]] || { tail -n 20 "$tmp/first-start" >&2; die 'the node did not report its PeerId'; }
        [[ -f $profile_dir/identity.json ]] || die "identity was not saved in $profile_dir"
        install -d -m 0755 "$(dirname "$peer_file")"
        printf '%s\n' "$peer" >"$peer_file"
        ok "new identity $peer"
    fi
fi
[[ -z $peer || " $known_peers " != *" $peer "* ]] || die "this is the identity of server 45 or 46. A new ingress must have its own"

step 'relay and keeper service'
encoded=${path//\//%%2F}
cat >"$tmp/unit" <<UNIT
[Unit]
Description=ME55 HTTPS ingress relay and mailbox keeper
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=10

[Service]
Type=simple
User=$user
Group=$user
StateDirectory=me55-edge
StateDirectoryMode=0700
WorkingDirectory=$state
Environment=XDG_DATA_HOME=$state
Environment=RUST_LOG=info
ExecStart=/opt/me55/current/ME55 --profile $profile --relay-server --mailbox-keeper --daemon --no-default-bootstrap --no-mdns --transport https-only --https-ingress-listen /ip4/127.0.0.1/tcp/$ws_port/x-parity-ws/$encoded --https-external /dns4/$host/tcp/443/x-parity-wss/$encoded/p2p/${peer:-PEER_ID_CREATED_ABOVE}
Restart=on-failure
RestartSec=5
TimeoutStopSec=20
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=
ReadWritePaths=$state
MemoryMax=512M
TasksMax=128
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
UNIT
put "$tmp/unit" "$unit" 0644
if [[ $changed == 1 ]]; then systemd-analyze verify "$unit"; systemctl daemon-reload; restart=1; fi
if [[ $apply == 1 ]]; then
    systemctl enable --quiet "$service"
    if [[ $restart == 1 ]] || ! systemctl is-active --quiet "$service"; then systemctl restart "$service"; fi
    for _ in $(seq 1 30); do
        [[ -n $(ss -H -ltn "src 127.0.0.1 and sport = :$ws_port") ]] && break
        sleep 1
    done
    pid=$(systemctl show "$service" --property=MainPID --value)
    [[ $pid != 0 && -n $(ss -H -ltnp "src 127.0.0.1 and sport = :$ws_port" | grep -F "pid=$pid,") ]] ||
        { journalctl -u "$service" -n 20 --no-pager >&2; die 'the relay did not open its loopback port'; }
    journalctl -q -o cat "_SYSTEMD_UNIT=$service" "_PID=$pid" | grep -F "Peer ID: $peer" >/dev/null || die 'the relay runs with an unexpected PeerId'
    extra=$(ss -H -ltnp | grep -F "pid=$pid," | grep -vF "127.0.0.1:$ws_port" || true)
    [[ -z $extra ]] || die "the relay opened an unexpected port: $extra"
    ok "$service is running, PeerId $peer, only 127.0.0.1:$ws_port is open"
else
    todo "enable and start $service"
fi

step 'site, certificate, nginx'
while IFS= read -r -d '' file; do
    put "$file" "/var/www/me55-cover/${file#"$site"/}" 0644
done < <(find "$site" -type f -print0 | sort -z)
[[ $apply == 0 ]] || install -d -m 0755 /var/www/me55-acme

# Only this host's own path opens the carrier: the old one would give it away.
sed -e "s|\"~^/live/updates\$\" 1;|\"~^$path\$\" 1;|" -e '/"~^\/me55\/transport\/v1\$" 1;/d' \
    -e '/^# The old path must stay/d' "$here/nginx-http-limits.conf" >"$tmp/limits"
[[ $(grep -c '^    "~^/.*\$" 1;$' "$tmp/limits") == 1 ]] || die 'nginx-http-limits.conf has an unexpected layout'
sed "s|http://127.0.0.1:ME55_WS_PORT/me55/transport/v1;|http://127.0.0.1:$ws_port$path;|" "$here/nginx-transport.conf" >"$tmp/transport"
grep -qF "proxy_pass http://127.0.0.1:$ws_port$path;" "$tmp/transport" || die 'nginx-transport.conf has an unexpected layout'

obtain=0
if [[ -z $cert ]]; then
    cert=/etc/letsencrypt/live/$host/fullchain.pem key=/etc/letsencrypt/live/$host/privkey.pem
    if [[ -f $cert ]]; then ok "certificate $cert"; else obtain=1; fi
fi
h2_listen=' http2' h2_on=''
if [[ -n $nginx_version ]] && at_least "$nginx_version" 1.25.1; then h2_listen='' h2_on='http2 on;'; fi
sed -e "s|ME55_HOST|$host|g" -e "s|ME55_TLS_CERT|$cert|" -e "s|ME55_TLS_KEY|$key|" \
    -e "s|ME55_H2_LISTEN|$h2_listen|" -e "s|ME55_H2_ON|$h2_on|" "$here/nginx-ingress-site.conf" |
    sed -e '/^    $/d' -e '/^# Replaced on install/d' >"$tmp/vhost"

reload() { nginx -t 2>"$tmp/nginx-t" || { cat "$tmp/nginx-t" >&2; die 'nginx -t failed'; }; systemctl reload-or-restart nginx; }
enable_site() {
    if [[ -e /etc/nginx/sites-enabled/default || -L /etc/nginx/sites-enabled/default ]]; then
        todo 'switch off the default nginx site'
        if [[ $apply == 1 ]]; then save /etc/nginx/sites-enabled/default; rm -f /etc/nginx/sites-enabled/default; fi
    fi
    if [[ $(readlink "$vhost_link" 2>/dev/null) != "$vhost" ]]; then
        todo "enable the site for $host"
        if [[ $apply == 1 ]]; then save "$vhost_link"; ln -sfn "$vhost" "$vhost_link"; fi
    fi
}
nginx_touched=1
if [[ $obtain == 1 ]]; then
    todo "get a Let's Encrypt certificate for $host over port 80"
    if [[ $apply == 1 ]]; then
        # Only the port 80 part of the site can work before the certificate exists.
        sed '/^# A visitor who does not name/,$d' "$tmp/vhost" >"$tmp/http-only"
        put "$tmp/http-only" "$vhost" 0644
        enable_site
        reload
        certbot certonly --webroot -w /var/www/me55-acme -d "$host" -m "$email" --agree-tos --no-eff-email --non-interactive --keep-until-expiring
    fi
fi
put "$tmp/limits" "$limits" 0644
put "$tmp/transport" "$snippet" 0644
put "$tmp/vhost" "$vhost" 0644
enable_site
if [[ $cert == /etc/letsencrypt/* ]]; then
    printf '#!/bin/sh\nnginx -t && systemctl reload nginx\n' >"$tmp/hook"
    put "$tmp/hook" "$hook" 0755
fi
if [[ $apply == 1 ]]; then
    reload
    ok 'nginx -t passed, nginx reloaded'
else
    todo 'check with nginx -t and reload'
fi

step 'firewall'
if [[ $firewall == 0 ]]; then
    printf '  note    skipped (--no-firewall); open 443, 80 and your SSH port yourself\n'
else
    # Every port sshd listens on, plus the one this session came through.
    ssh_ports=$( { sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'
        ss -H -ltnp | awk '/"sshd"|"systemd"/ {sub(/.*:/, "", $4); print $4}' | while read -r p; do
            [[ $p == 22 ]] && echo "$p"; done
        [[ -z ${SSH_CONNECTION:-} ]] || awk '{print $4}' <<<"$SSH_CONNECTION"; } | sort -un | tr '\n' ' ')
    if [[ -z ${ssh_ports// /} ]]; then
        printf '  note    no SSH server found, opening port 22 to be safe\n'
        ssh_ports='22 '
    fi
    todo "allow only TCP ${ssh_ports}(SSH), 80 and 443"
    if [[ $apply == 1 ]]; then
        for port in $ssh_ports 80 443; do ufw allow "$port/tcp" >/dev/null; done
        ufw default deny incoming >/dev/null
        ufw default allow outgoing >/dev/null
        ufw --force enable >/dev/null
        ufw status | sed 's/^/          /'
    fi
fi

if [[ $apply == 0 ]]; then
    printf '\nNothing was changed. Add --apply to do it.\n'
    exit 0
fi

step 'result'
probe() {
    : >"$tmp/head"; : >"$tmp/body"
    curl -sk --http1.1 --max-time 10 --resolve "$host:443:127.0.0.1" -o "$tmp/body" -D "$tmp/head" "$@" || true
    grep -vi '^date:' "$tmp/head" || printf 'no answer\n'
    cat "$tmp/body"
}
[[ $(probe "https://$host/" | head -n1) == *' 200'* ]] || die 'the site does not answer'
absent=${path%?}0
[[ $absent != "$path" ]] || absent=${path%?}1
for method in GET POST; do
    probe -X "$method" "https://$host$path" >"$tmp/a"
    probe -X "$method" "https://$host$absent" >"$tmp/b"
    cmp -s "$tmp/a" "$tmp/b" || die "$method $path differs from a missing page"
done
ok "$path looks like a missing page"
upgrade=(-H 'Upgrade: websocket' -H 'Connection: Upgrade' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==')
# The accepted connection stays open, so curl always ends by timeout here.
for attempt in 1 2 3; do
    probe --max-time 5 "${upgrade[@]}" "https://$host$path" >"$tmp/a"
    [[ $(head -n1 "$tmp/a") == *' 101'* ]] && break
    [[ $attempt != 3 ]] || { head -n1 "$tmp/a" >&2; die 'a correct handshake was not accepted'; }
    sleep 2
done
ok 'a correct WebSocket handshake reaches the relay'
trap - EXIT
rm -rf -- "$tmp"
cat <<RESULT

READY. Public data of the new ingress (no secrets). Entry for nodes.json:
    {
      "peer_id": "$peer",
      "https": [ { "host": "$host", "path": "$path" } ],
      "keeper": true
    }
RESULT
[[ ! -d $backup ]] || printf 'Previous files: %s\n' "$backup"
