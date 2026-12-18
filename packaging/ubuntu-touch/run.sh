#!/bin/sh
# Private local bridge session; the packaged www directory contains no token.
set -eu
umask 077
APPDIR="$(dirname "$(readlink -f "$0")")"
LOGDIR="${XDG_CACHE_HOME:-$HOME/.cache}/me55"
RUNDIR="${XDG_RUNTIME_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}}/me55-bridge"
mkdir -p "$LOGDIR" "$RUNDIR"
chmod 700 "$RUNDIR"
if ! mkdir "$RUNDIR/start.lock" 2>/dev/null; then
  printf '%s\n' 'ME55 bridge startup is already in progress.' >&2
  exit 1
fi
trap 'rmdir "$RUNDIR/start.lock" 2>/dev/null || true' 0
trap 'exit 1' 1 2 15
RELAY="/ip4/46.21.250.147/tcp/4001/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1"
PORT=8787

NODE_PID=""
if [ -f "$RUNDIR/node.pid" ]; then
  NODE_PID="$(cat "$RUNDIR/node.pid")"
  case "$NODE_PID" in ''|*[!0-9]*) NODE_PID="" ;; esac
fi
if [ -n "$NODE_PID" ] && kill -0 "$NODE_PID" 2>/dev/null \
   && [ "$(readlink -f "/proc/$NODE_PID/exe" 2>/dev/null || true)" = "$APPDIR/ME55" ] \
   && [ -f "$RUNDIR/session.token" ]; then
  TOKEN="$(cat "$RUNDIR/session.token")"
else
  TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  printf '%s\n' "$TOKEN" > "$RUNDIR/session.token"
  ME55_WEBBRIDGE_TOKEN="$TOKEN" "$APPDIR/ME55" --profile ut2 --webbridge "$PORT" --no-default-bootstrap --bootstrap "$RELAY" --relay "$RELAY" \
    > "$LOGDIR/node.log" 2>&1 &
  NODE_PID=$!
  printf '%s\n' "$NODE_PID" > "$RUNDIR/node.pid"
fi
if ! printf '%s' "$TOKEN" | LC_ALL=C grep -Eq '^[0-9a-f]{64}$'; then
  printf '%s\n' 'ME55 private bridge session is invalid.' >&2
  exit 1
fi

# Runtime files are 0600 inside a 0700 directory. Only the trusted shell loads
# the bootstrap; no token is placed in a URL, log or installed public asset.
printf 'window.__ME55_BRIDGE_TOKEN__="%s";\n' "$TOKEN" > "$RUNDIR/bridge-session.js"
escape_path() { printf '%s' "$1" | sed 's/%/%25/g; s/ /%20/g; s/#/%23/g; s/?/%3F/g; s/"/%22/g; s/&/%26/g'; }
BASE="file://$(escape_path "$APPDIR/www/")"
AUTH="file://$(escape_path "$RUNDIR/bridge-session.js")"
awk -v base="$BASE" -v auth="$AUTH" '
  /<script[^>]*src="me55-bridge.js"/ { next }
  { print }
  /<head>/ {
    print "  <base href=\"" base "\">"
    print "  <script src=\"" auth "\" defer></script>"
    print "  <script src=\"me55-bridge.js\" defer></script>"
  }
' "$APPDIR/www/index.html" > "$RUNDIR/index.html"

i=0
while [ "$i" -lt 50 ]; do
  if ! kill -0 "$NODE_PID" 2>/dev/null; then
    printf '%s\n' 'ME55 node exited before bridge startup; inspect the private node log.' >&2
    exit 1
  fi
  if nc -z 127.0.0.1 "$PORT" 2>/dev/null; then break; fi
  i=$((i+1)); sleep 0.1
done
if [ "$i" -ge 50 ]; then
  printf '%s\n' 'ME55 bridge did not become available.' >&2
  exit 1
fi
rmdir "$RUNDIR/start.lock"
trap - 0 1 2 15
exec webapp-container --store-session-cookies --webappName=ME55 \
  --webappUrlPatterns="file:///*" "file://$RUNDIR/index.html" > "$LOGDIR/webapp.log" 2>&1
