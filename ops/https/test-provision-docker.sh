#!/usr/bin/env bash
# Rehearse provision-ingress.sh, host-audit.sh and deploy-user.sh in a disposable
# systemd container, then delete it.
# usage: test-provision-docker.sh LINUX_ME55_BINARY [BASE_IMAGE] [OLD_ME55_BINARY]
#        LINUX_ME55_BINARY may also be VOLUME:/path for a file in a Docker volume.
#        OLD_ME55_BINARY (same form, same volume) also rehearses the upgrade of 46.
set -euo pipefail
export MSYS_NO_PATHCONV=1
binary=${1:?Linux ME55 binary built with --features https-transport}
base=${2:-ubuntu:24.04}
old=${3:-}
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && { pwd -W 2>/dev/null || pwd; })
image=me55-provision-test:${base//[^a-z0-9.]/-}
name=me55-provision-test-$$
docker build -q -t "$image" - <<DOCKER
FROM $base
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd systemd-sysv dbus openssh-server iproute2 procps python3 openssl curl ca-certificates iptables sudo >/dev/null
RUN touch /run/me55-disposable-test; echo 'f /run/me55-disposable-test' >/etc/tmpfiles.d/me55-test.conf
CMD ["/sbin/init"]
DOCKER
case $binary in
[A-Za-z]:* | /* | .*) mount=(-v "$binary:/in/ME55:ro") inside=/in/ME55 ;;
*) mount=(-v "${binary%%:*}:/in:ro") inside=/in/${binary#*:/} ;;
esac
if [[ -n $old ]]; then
    case $old in
    [A-Za-z]:* | /* | .*) mount+=(-v "$old:/in-old/ME55:ro") inside_old=/in-old/ME55 ;;
    *) inside_old=/in/${old#*:/} ;;
    esac
fi
docker run -d --rm --name "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp:exec "${mount[@]}" -v "$repo:/repo:ro" "$image" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 30); do
    docker exec "$name" test -f /run/me55-disposable-test 2>/dev/null && docker exec "$name" systemctl is-system-running 2>/dev/null | grep -E 'running|degraded' >/dev/null && break
    sleep 1
done
docker exec "$name" bash /repo/ops/https/test-provision.sh /repo "$inside"
docker exec "$name" bash /repo/ops/host/test-host-tools.sh /repo "$inside"
[[ -z $old ]] || docker exec "$name" bash /repo/ops/bootstrap/test-install-keeper.sh /repo "$inside_old" "$inside"
