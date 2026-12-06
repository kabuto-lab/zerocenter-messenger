#!/usr/bin/env bash
# Read-only target inventory. No profile/secret contents, installs or reloads.
set -euo pipefail
if [[ $# != 3 ]]; then
  echo 'usage: preflight.sh SERVICE PUBLIC_HOST CANDIDATE_PORT' >&2
  exit 2
fi
service=$1
origin_host=$2
backend_port=$3
[[ $service =~ ^[A-Za-z0-9_@.-]+\.service$ ]] || exit 2
[[ $origin_host =~ ^[A-Za-z0-9.-]+$ ]] || exit 2
[[ $backend_port =~ ^[0-9]{1,5}$ ]] || exit 2
((10#$backend_port > 0 && 10#$backend_port <= 65535)) || exit 2
printf 'utc=%s\nhost=%s\nservice=%s\norigin=%s\n' "$(date -u +%FT%TZ)" "$(hostname)" "$service" "$origin_host"
uname -sm
command -v nginx
nginx -v
nginx -t
systemctl show "$service" --property=ActiveState,SubState,MainPID,User,Group,WorkingDirectory,MemoryMax,LimitNOFILE,TasksMax
readlink -f /opt/me55/current/ME55
sha256sum /opt/me55/current/ME55
df -h /opt/me55 /var/lib
printf '\nListening TCP sockets (public addresses, no payload):\n'
ss -ltnp
if [[ -n $(ss -H -ltn "( sport = :$backend_port )") ]]; then
  echo "BLOCKED: candidate backend port $backend_port is occupied" >&2
  exit 3
fi
printf '\nCandidate backend port %s is free at inventory time.\n' "$backend_port"
getent ahosts "$origin_host"
printf '\nTLS1.3 certificate and hostname verification:\n'
timeout 15 openssl s_client -tls1_3 -alpn http/1.1 -connect "$origin_host:443" \
  -servername "$origin_host" -verify_hostname "$origin_host" -verify_return_error -brief </dev/null
