#!/usr/bin/env bash
# Disposable rehearsal of provision-ingress.sh. Runs INSIDE a throwaway container
# with systemd, never on a real server. Start it with test-provision-docker.sh.
# usage: test-provision.sh REPOSITORY ME55_BINARY
set -euo pipefail
[[ -f /run/me55-disposable-test ]] || { echo 'refusing: this is not the disposable test container' >&2; exit 2; }
repo=$1 binary=$2
work=$(mktemp -d)
cp -R "$repo/ops" "$work/ops"
https=$work/ops/https
host=tables.example.test
cd "$work"
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; exit 1; }
# Missing directories are fine before the first install.
tree() { { find /etc/nginx /etc/systemd/system /opt /var/lib /var/www /etc/me55-edge /srv -xdev \
    \( -path '/var/lib/apt*' -o -path '/var/lib/dpkg*' -o -path '/var/lib/systemd*' -o -path '/var/lib/me55-edge/*' -o -path '/var/lib/ufw*' \) -prune \
    -o -type d -printf '%p %m %u\n' -o -printf '%p %T@ %s %m %u %l\n' 2>/dev/null || true; } | sort | sha256sum; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 60 -subj "/CN=$host" \
    -addext "subjectAltName=DNS:$host" -keyout key.pem -out cert.pem 2>/dev/null
sha=$(sha256sum "$binary" | cut -d' ' -f1)
args=(--host "$host" --binary "$binary" --binary-sha256 "$sha" --tls-cert cert.pem --tls-key key.pem)

for script in "$work"/ops/*/*.sh; do bash -n "$script"; done
pass 'bash -n on every ops script'

before=$(tree)
bash "$https/provision-ingress.sh" "${args[@]}" >plan.log 2>&1 || { cat plan.log; fail 'plan mode'; }
[[ $(tree) == "$before" ]] || fail 'plan mode changed files'
! getent passwd me55-edge >/dev/null || fail 'plan mode created a user'
grep -q 'Nothing was changed' plan.log
pass 'plan mode changes nothing'

mkdir /var/lib/me55-standby
if bash "$https/provision-ingress.sh" "${args[@]}" --apply >refuse.log 2>&1; then fail 'ran on a server that already has ME55'; fi
grep -q 'already runs ME55' refuse.log; rmdir /var/lib/me55-standby
for bad in '--path /me55/x' '--path /a/../b' '--host 192.0.2.1' '--host other.example.test' "--binary-sha256 ${sha//[0-9]/0}" '--ws-port 443'; do
    # shellcheck disable=SC2086
    if bash "$https/provision-ingress.sh" "${args[@]}" $bad --apply >refuse.log 2>&1; then fail "accepted $bad"; fi
done
[[ $(tree | cut -c1-10) ]] && ! getent passwd me55-edge >/dev/null || fail 'a refused run changed the server'
pass 'wrong input and servers 45/46 are refused before any change'

bash "$https/provision-ingress.sh" "${args[@]}" --apply >apply.log 2>&1 || { cat apply.log; fail 'first apply'; }
cat apply.log
peer=$(</etc/me55-edge/peer-id)
pass "first apply, new identity $peer"
[[ $(stat -c '%U:%a' /var/lib/me55-edge) == me55-edge:700 ]] || fail 'state directory is readable by others'
[[ $(stat -c '%a' /var/lib/me55-edge/ME55/edge/identity.json) == 600 && $(stat -c '%a' /var/lib/me55-edge/ME55/edge/dek.key) == 600 ]] || fail 'key file mode'
[[ -f /var/lib/me55-edge/ME55/edge/keeper.db ]] || fail 'mailbox keeper storage was not created'
pass 'key files are private, mailbox keeper storage exists'

before=$(tree)
bash "$https/provision-ingress.sh" "${args[@]}" --apply >again.log 2>&1 || { cat again.log; fail 'second apply'; }
[[ $(tree) == "$before" ]] || fail 'second apply changed files'
[[ $(</etc/me55-edge/peer-id) == "$peer" ]] || fail 'identity changed'
! grep '  do  ' again.log | grep -v 'allow only TCP' || fail 'second apply was not a no-op'
pass 'second apply is a no-op, identity kept'

# A broken template must not take the site down.
cp "$https/nginx-ingress-site.conf" good.conf
sed -i 's/server_tokens off;/server_tokens broken_value;/' "$https/nginx-ingress-site.conf"
if bash "$https/provision-ingress.sh" "${args[@]}" --apply >broken.log 2>&1; then fail 'accepted a broken nginx file'; fi
grep -q 'Putting the previous nginx files back' broken.log || fail 'no rollback'
cp good.conf "$https/nginx-ingress-site.conf"
[[ $(tree) == "$before" ]] || { tree; fail 'rollback did not restore nginx files'; }
nginx -t 2>/dev/null
[[ $(curl -sk --resolve "$host:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$host/") == 200 ]] || fail 'site down after rollback'
pass 'a broken nginx file is rolled back, the site stays up'

# What a scanner sees.
get() { : >./head; : >./body; curl -sk --max-time 10 --resolve "$host:443:127.0.0.1" -o body -D ./head "$@" || true
    tr -d '\r' <./head | grep -vi '^date:' || echo 'no answer'
    sed '/^[Dd]ate: /d' body; } # curl -I writes the head, clock included, to the body file too
# Protocol and code only. Not a pipe: pipefail would count a closed pipe as a failure.
status() { get "$@" >answer; cut -d' ' -f1,2 answer | sed -n 1p; }
ws=(-H 'Upgrade: websocket' -H 'Connection: Upgrade' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==')
for http in --http1.0 --http1.1 --http2; do
    for method in GET POST PUT OPTIONS; do
        get $http -X $method "https://$host/live/updates" >a; get $http -X $method "https://$host/live/updatez" >b
        cmp a b || fail "$http $method differs"
    done
    get $http -I "https://$host/live/updates" >a; get $http -I "https://$host/live/updatez" >b
    cmp a b || fail "$http HEAD differs"
done
[[ $(status --http2 "https://$host/live/updates") == 'HTTP/2 404' ]] || fail 'HTTP/2 is not on'
[[ $(status --http1.1 "${ws[@]}" "https://$host/me55/transport/v1") == 'HTTP/1.1 404' ]] || fail 'the old path works on a new host'
systemctl stop me55-edge
get --http1.1 "${ws[@]}" "https://$host/live/updates" >a; get --http1.1 "${ws[@]}" "https://$host/live/updatez" >b
cmp a b || fail 'a stopped relay is visible'
systemctl start me55-edge
pass 'carrier path equals a missing page (HTTP/1.0, 1.1, 2; relay stopped); old path absent'
shown() { openssl s_client -connect 127.0.0.1:443 "$@" </dev/null >tls.log 2>&1 || true; grep -q 'BEGIN CERTIFICATE' tls.log; }
shown -servername "$host" || fail 'the certificate check itself does not work'
! shown -servername another.example.test || fail 'certificate shown for a foreign name'
! shown -noservername || fail 'certificate shown without a name'
pass 'the server does not introduce itself to a visitor who does not know its name'
ss -H -ltnp | awk '{print $4, $6}' | tee ports
! grep ME55 ports | grep -v '^127.0.0.1:19443 ' || fail 'the relay listens in public'
ufw status | grep 'Status: active' >/dev/null || fail 'firewall is off'
pass 'the relay listens on loopback only, firewall is on'

# First and repeated manifest publication with the real, already public old pair.
publish() {
    bash "$work/ops/bootstrap/publish-pair.sh" "$work/ops/bootstrap" "$(sha256sum <"$work/ops/bootstrap/manifest.json" | cut -d' ' -f1)" \
        "$(sha256sum <"$work/ops/bootstrap/manifest.json.sig" | cut -d' ' -f1)" "$1"
}
published() { bash "$work/ops/bootstrap/publish-pair.sh" | sed -n "s/^$1  *//p"; }
[[ $(status --http1.1 "https://$host/assets/site-data.json") == 'HTTP/1.1 404' ]] || fail 'manifest address before publication'
[[ $(published NOW) == none ]] || fail 'state before the first publication'
publish none >publish.log 2>&1 || { cat publish.log; fail 'first publication'; }
if publish none >/dev/null 2>&1; then fail 'none accepted although a manifest is published'; fi
publish "$(published NOW)" >/dev/null 2>&1 || fail 'repeated publication'
for end in '' .sig; do
    curl -sk --resolve "$host:443:127.0.0.1" "https://$host/assets/site-data.json$end" | cmp - "$work/ops/bootstrap/manifest.json$end" || fail "published bytes differ: $end"
done
back=$(published BACK)
bash "$work/ops/bootstrap/publish-pair.sh" --back "$back" >/dev/null && [[ $(published BACK) == "$back" ]] || fail 'return to a version'
! bash "$work/ops/bootstrap/publish-pair.sh" --back /etc 2>/dev/null || fail 'published a foreign folder'
[[ -z $(find /tmp -maxdepth 1 -name 'me55-p12.*') ]] || fail 'publication left files in /tmp'
pass 'first and repeated manifest publication on a mirror, exact bytes served'

systemctl restart nginx me55-edge; sleep 3
journalctl -q -o cat -u me55-edge | grep -F "Peer ID: $peer" >/dev/null || fail 'identity after restart'
pass 'identity survives a restart'
# Let's Encrypt branch with a stand-in for certbot: the real one needs a public
# server. The stand-in checks what certbot relies on, then issues a local pair.
host2=menu.example.test
echo "127.0.0.1 $host2" >>/etc/hosts
cat >/usr/local/bin/certbot <<'STUB'
#!/bin/bash
set -e
[[ " $* " == *" certonly --webroot -w /var/www/me55-acme -d menu.example.test "* ]]
mkdir -p /var/www/me55-acme/.well-known/acme-challenge /etc/letsencrypt/live/menu.example.test
echo token >/var/www/me55-acme/.well-known/acme-challenge/probe
[[ $(curl -s http://menu.example.test/.well-known/acme-challenge/probe) == token ]]
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj /CN=menu.example.test \
    -addext subjectAltName=DNS:menu.example.test -keyout /etc/letsencrypt/live/menu.example.test/privkey.pem \
    -out /etc/letsencrypt/live/menu.example.test/fullchain.pem 2>/dev/null
STUB
chmod +x /usr/local/bin/certbot; hash -r
acme=(--host "$host2" --binary "$binary" --binary-sha256 "$sha" --acme-email owner@example.test --path /feed/latest)
bash "$https/provision-ingress.sh" "${acme[@]}" --apply >acme.log 2>&1 || { tail -n 30 acme.log; fail 'certificate branch'; }
[[ -x /etc/letsencrypt/renewal-hooks/deploy/me55-nginx-reload.sh ]] || fail 'no reload after renewal'
[[ $(</etc/me55-edge/peer-id) == "$peer" ]] || fail 'a new name changed the identity'
[[ $(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "http://$host2/x") == "301 https://$host2/x" ]] || fail 'no redirect to https'
bash "$https/provision-ingress.sh" "${acme[@]}" --apply >acme2.log 2>&1 || { tail -n 30 acme2.log; fail 'certificate branch, second run'; }
! grep '  do  ' acme2.log | grep -v 'allow only TCP' || fail 'second run with a certificate was not a no-op'
pass 'certificate branch (stand-in certbot), change of name and path, identity kept'
# A server for the ordinary entry with a saved profile: direct port, old and neutral addresses together.
saved=$work/saved; mkdir -m 0700 "$saved"
systemctl disable --now --quiet me55-edge
cp /var/lib/me55-edge/ME55/edge/{identity.json,dek.key,messages.db,keeper.db} "$saved/"
# The relay was cut off in the middle of a write: without its journal this copy is damaged.
python3 - "$saved/messages.db" <<'PY'
import os,shutil,sqlite3,sys
path=sys.argv[1]; db=sqlite3.connect(path,isolation_level=None)
db.execute('PRAGMA cache_size=2'); db.execute('BEGIN'); db.execute('CREATE TABLE junk(x)')
db.executemany('INSERT INTO junk VALUES(?)',[('y'*3000,)]*500); db.execute('UPDATE sqlite_sequence SET seq=seq') if db.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'").fetchone() else None
os.path.getsize(path+'-journal'); shutil.copy(path,'/root/alone.db')
try: bad=sqlite3.connect('/root/alone.db').execute('PRAGMA integrity_check').fetchall()!=[('ok',)]
except sqlite3.DatabaseError: bad=True
print('without the journal the copy is damaged:',bad); sys.stdout.flush(); os._exit(0 if bad else 1)
PY
rm -rf /var/lib/me55-edge /etc/me55-edge /opt/me55 /etc/systemd/system/me55-edge.service /etc/nginx/sites-*/me55-edge.conf \
    /etc/nginx/snippets/me55-* /etc/nginx/conf.d/me55-* /srv/me55-bootstrap/current
systemctl daemon-reload; userdel me55-edge
primary=("${args[@]}" --primary --restore "$saved")
before=$(tree)
bash "$https/provision-ingress.sh" "${primary[@]}" >plan2.log 2>&1 || { cat plan2.log; fail 'plan of the primary'; }
[[ $(tree) == "$before" ]] || fail 'plan of the primary changed files'
bash "$https/provision-ingress.sh" "${primary[@]}" --apply >primary.log 2>&1 || { tail -n 40 primary.log; fail 'primary'; }
[[ $(</etc/me55-edge/peer-id) == "$peer" ]] || fail 'the saved identity was not used'
[[ $(stat -c '%U:%a' /var/lib/me55-edge/ME55/edge/dek.key) == me55-edge:600 ]] || fail 'restored key file mode'
python3 - /var/lib/me55-edge/ME55/edge/messages.db <<'PY' || fail 'the interrupted write was not undone'
import sqlite3,sys
db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)
sys.exit(db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute("SELECT count(*) FROM sqlite_master WHERE name='junk'").fetchone()[0])
PY
[[ -n $(ss -H -ltn 'sport = :4001') ]] || fail 'direct port is closed'
ufw status | grep '^4001/tcp' >/dev/null || fail 'direct port is blocked by the firewall'
for carrier in /me55/transport/v1 /live/updates; do
    [[ $(status --http1.1 --max-time 3 "${ws[@]}" "https://$host$carrier") == 'HTTP/1.1 101' ]] || fail "no tunnel on $carrier"
    for http in --http1.1 --http2; do
        get $http "https://$host$carrier" >a; get $http "https://$host${carrier%?}z" >b
        cmp a b || fail "$http $carrier differs from a missing page"
    done
done
publish none >/dev/null 2>&1 || fail 'publication on the primary'
for name in me55/bootstrap/manifest.json assets/site-data.json; do for end in '' .sig; do
    curl -sk --resolve "$host:443:127.0.0.1" "https://$host/$name$end" | cmp - "$work/ops/bootstrap/manifest.json$end" || fail "$name$end differs"
done; done
rm -r "$saved" # the owner shreds the copy after the check from outside
before=$(tree)
bash "$https/provision-ingress.sh" "${primary[@]}" --apply >primary2.log 2>&1 || { tail -n 30 primary2.log; fail 'primary, second run'; }
[[ $(tree) == "$before" && $(</etc/me55-edge/peer-id) == "$peer" ]] || fail 'second run of the primary changed something'
pass 'primary from a saved profile: same identity, port 4001, old and neutral addresses, repeatable'
echo 'ALL PASS'
